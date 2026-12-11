from state import connect
"""A Telegram identity can use exactly one billing customer across both bots."""


def initialize(bot, read_snapshot):
    # The retired transport assigns every panel to its configured owner.
    # Keep its user registry and transport, and derive access from customer links.
    bot.seed_identities = lambda db: None

    def upsert_user(uid, username='', first_name=''):
        with bot.db_connect() as db:
            stamp = bot.now_text()
            db.execute("""INSERT INTO telegram_users(telegram_id,username,first_name,created_at,updated_at)
                VALUES (?,?,?,?,?) ON CONFLICT(telegram_id) DO UPDATE SET
                username=excluded.username, first_name=excluded.first_name, updated_at=excluded.updated_at""",
                (uid, username, first_name, stamp, stamp))

    def customer_id(uid):
        with connect() as db:
            row = db.execute('SELECT customer_id FROM telegram_customer_links WHERE telegram_id=?', (uid,)).fetchone()
        return row[0] if row else None

    def assigned_panels(uid):
        account = customer_id(uid)
        if account is None:
            return []
        try:
            customer = next((c for c in read_snapshot()['customers']
                             if c['id'] == account and c.get('enabled', True)), None)
        except (OSError, ValueError, KeyError):
            return []
        return sorted(panel_ids(customer)) if customer else []

    bot.upsert_user = upsert_user
    bot.customer_id = customer_id
    bot.assigned_panels = assigned_panels
    with connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS telegram_customer_links (
            telegram_id BIGINT PRIMARY KEY CHECK (telegram_id > 0),
            customer_id TEXT NOT NULL CHECK (customer_id <> '')
        )""")
        db.execute("""CREATE INDEX IF NOT EXISTS telegram_customer_links_account
                      ON telegram_customer_links(customer_id)""")


def panel_ids(customer):
    return {panel['panel_id'] for panel in customer['wallet']['panels']}


def link(bot, uid, account):
    with connect() as db:
        db.execute('INSERT INTO telegram_customer_links VALUES (?,?) ON CONFLICT(telegram_id) DO NOTHING',
                   (uid, account))
        return db.execute('SELECT customer_id FROM telegram_customer_links WHERE telegram_id=?',
                          (uid,)).fetchone()[0] == account


def unlink(bot, uid, account):
    with connect() as db:
        return bool(db.execute('DELETE FROM telegram_customer_links WHERE telegram_id=? AND customer_id=?',
                               (uid, account)).rowcount)


def list_for_customer(bot, account):
    with connect() as db:
        return [uid for uid, in db.execute('SELECT telegram_id FROM telegram_customer_links WHERE customer_id=? '
                                          'ORDER BY telegram_id', (account,))]


def recipients(bot, account):
    with connect() as db:
        return [uid for uid, in db.execute("""SELECT telegram_id FROM telegram_customer_links l
            WHERE l.customer_id=? AND NOT EXISTS (SELECT 1 FROM dashboard_alert_mutes m
                WHERE m.telegram_id=l.telegram_id AND m.customer_id=l.customer_id) ORDER BY telegram_id""",
            (account,))]
