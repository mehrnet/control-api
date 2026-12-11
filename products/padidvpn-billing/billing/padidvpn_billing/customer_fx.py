"""Fixed-price package settlement into the customer's primary wallet currency."""
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
import json
import time
from urllib.request import Request, urlopen


CURRENCIES = frozenset({'USD', 'IRT'})
USD_QUOTE_URL = 'https://rates-api.mehrnet.com/rate/USD'
MAX_QUOTE_AGE_MS = 15 * 60 * 1000
QUOTE_WINDOW_MS = 5 * 60 * 1000
QUOTE_PAIR = 'USD/IRT'
QUOTE_UNSET = object()
# Keep twelve additional decimal places below the wallet's millionth unit.
SUBUNITS = 10**12


class RateUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Quote:
    toman_per_usd: Decimal
    timestamp_ms: int
    window_start_ms: int | None = None
    captured_at_ms: int | None = None

    def details(self):
        details = {'pair': QUOTE_PAIR, 'url': USD_QUOTE_URL, 'side': 'sell',
                   'irt_per_usd': str(self.toman_per_usd), 'timestamp_ms': self.timestamp_ms}
        if self.window_start_ms is not None:
            details.update(window_start_ms=self.window_start_ms, captured_at_ms=self.captured_at_ms)
        return details


def clock_ms():
    return time.time_ns() // 1_000_000


def quote_window(at_ms):
    return at_ms // QUOTE_WINDOW_MS * QUOTE_WINDOW_MS


def initialize_quotes(db):
    db.execute('''CREATE TABLE IF NOT EXISTS customer_fx_quotes (
        pair TEXT NOT NULL, window_start_ms BIGINT NOT NULL, exchange_rate TEXT NOT NULL,
        source_timestamp_ms BIGINT NOT NULL, captured_at_ms BIGINT NOT NULL,
        PRIMARY KEY (pair,window_start_ms)
    )''')


def _read_quote(db, window):
    row = db.execute('''SELECT exchange_rate,source_timestamp_ms,captured_at_ms
        FROM customer_fx_quotes WHERE pair=? AND window_start_ms=?''', (QUOTE_PAIR, window)).fetchone()
    if row is None:
        return None
    quote = Quote(Decimal(row['exchange_rate']), int(row['source_timestamp_ms']),
                  window, int(row['captured_at_ms']))
    validate_quote(quote)
    return quote


def read_locked_quote(store, *, at_ms=None):
    window = quote_window(clock_ms() if at_ms is None else at_ms)
    with store.connect() as db:
        return _read_quote(db, window)


def locked_quote(store, *, at_ms=None):
    """Keep the first valid market quote for each reconciliation window."""
    requested = clock_ms() if at_ms is None else at_ms
    window = quote_window(requested)
    previous = read_locked_quote(store, at_ms=requested)
    if previous:
        return previous
    if quote_window(clock_ms()) != window:
        raise RateUnavailable('no retained quote for the requested reconciliation window')
    quote = fetch_quote()
    captured = clock_ms()
    if quote_window(captured) != window:
        raise RateUnavailable('quote arrived after the reconciliation window changed')
    validate_quote(quote, at_ms=captured)
    with store.connect() as db:
        db.execute('''INSERT INTO customer_fx_quotes
            (pair,window_start_ms,exchange_rate,source_timestamp_ms,captured_at_ms)
            VALUES (?,?,?,?,?) ON CONFLICT(pair,window_start_ms) DO NOTHING''',
            (QUOTE_PAIR, window, str(quote.toman_per_usd), quote.timestamp_ms, captured))
        return _read_quote(db, window)


def fetch_quote():
    try:
        request = Request(USD_QUOTE_URL, headers={
            'Accept': 'application/json', 'User-Agent': 'O3-PanelBilling/1.0',
        })
        with urlopen(request, timeout=5) as response:
            data = json.loads(response.read(8192), parse_float=Decimal)
        if data['symbol'] != 'USD' or data['base'] != 'IRT' or data['category'] != 'market':
            raise ValueError('unexpected market quote')
        sell = data['sell']
        if type(sell) not in (Decimal, int):
            raise ValueError('expected a numeric quote')
        quote = Quote(Decimal(sell), data['timestamp'])
        validate_quote(quote)
        return quote
    except (OSError, KeyError, ValueError, TypeError, ArithmeticError) as exc:
        raise RateUnavailable('Mehr Rates did not return a valid USD/IRT market quote') from exc


def validate_quote(quote, *, at_ms=None):
    if quote.window_start_ms is not None:
        if type(quote.captured_at_ms) is not int or quote_window(quote.captured_at_ms) != quote.window_start_ms:
            raise RateUnavailable('invalid captured quote window')
        now = quote.captured_at_ms
    else:
        now = clock_ms() if at_ms is None else at_ms
    if (type(quote.timestamp_ms) is not int or not -60_000 <= now - quote.timestamp_ms <= MAX_QUOTE_AGE_MS
            or not quote.toman_per_usd.is_finite() or not 0 < quote.toman_per_usd <= 10**9):
        raise RateUnavailable('Mehr Rates USD/IRT market quote is stale or invalid')


def settle(native_units, source, destination, quote=None, carry=0):
    if source not in CURRENCIES or destination not in CURRENCIES:
        raise ValueError('unsupported currency')
    factor = Fraction(1)
    if destination != source:
        if quote is None:
            raise RateUnavailable('USD/IRT conversion requires a market quote')
        validate_quote(quote)
        factor = Fraction(quote.toman_per_usd)
        if source == 'IRT':
            factor = 1 / factor
    payable = Fraction(native_units) * factor * SUBUNITS
    return divmod(payable.numerator // payable.denominator + carry, SUBUNITS)


def precise_money(units, places=18):
    """Serialize amounts represented in wallet millionths without using floats."""
    exact = Fraction(units) * 10**(places - 6)
    scaled = exact.numerator // exact.denominator
    whole, fraction = divmod(abs(scaled), 10**places)
    sign = '-' if scaled < 0 else ''
    return f'{sign}{whole}.{fraction:0{places}d}'


def settlement_details(native_units, native_currency, wallet_units, wallet_currency, quote):
    usd = None
    if native_currency == 'USD':
        usd = precise_money(native_units)
    elif wallet_currency == 'USD':
        usd = precise_money(wallet_units)
    elif quote is not None:
        validate_quote(quote)
        usd = precise_money(Fraction(native_units) / Fraction(quote.toman_per_usd))
    return {
        'native_currency': native_currency, 'native_amount': precise_money(native_units),
        'wallet_currency': wallet_currency, 'wallet_amount': precise_money(wallet_units, 6),
        'usd_amount': usd, 'fx': quote.details() if quote else None,
    }
