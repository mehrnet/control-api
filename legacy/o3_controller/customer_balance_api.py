"""Authenticated account-wallet HTTP routes, isolated from panel mutation APIs."""
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from .customer_balances import CustomerBalances


def register_customer_balance_api(app, prefix, store, require_account, require_root, root_id):
    balances = CustomerBalances(store)
    balances.initialize()

    def selected(principal, requested):
        is_root = principal.get('role') == 'root'
        own = str(principal['account_id']) if is_root else balances.customer_for_login(str(principal['account_id']))
        if not own:
            raise HTTPException(404, 'no billing customer is linked to this account')
        if not is_root and not {p['panel_id'] for p in balances.panels(own)}.issubset(set(principal.get('panel_ids') or [])):
            raise HTTPException(403, 'billing customer assignments exceed your current panel grants')
        account_id = requested or own
        if account_id != own and not is_root:
            raise HTTPException(403, 'customer account is outside your scope')
        if account_id != root_id and balances.customer(account_id) is None:
            raise HTTPException(404, 'customer account not found')
        return account_id

    def response(value):
        return JSONResponse(value, headers={'Cache-Control': 'no-store, private'})

    @app.get(prefix + '/api/v1/billing')
    def billing(request: Request, account_id: str | None = None, summary: bool = False):
        principal = require_account(request)
        target = selected(principal, account_id)
        return response(balances.read(target, root=target == root_id, include_history=not summary))

    @app.get(prefix + '/api/v1/billing/usage')
    def usage(request: Request, range: str = 'day', account_id: str | None = None,
              panel_id: str | None = None):
        principal = require_account(request)
        target = selected(principal, account_id)
        try:
            return response(balances.usage(target, range, panel_id, root=target == root_id))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc

    @app.get(prefix + '/api/v1/admin/billing')
    def customers(request: Request):
        require_root(request)
        return response({'customers': balances.customers()})

    @app.post(prefix + '/api/v1/admin/billing/customers')
    def save_customer(payload: dict, request: Request):
        principal = require_root(request)
        try:
            customer_id = str(payload.get('account_id') or '')
            existing = balances.customer(customer_id) or {}
            login_id = payload.get('login_account_id') if 'login_account_id' in payload else existing.get('login_account_id')
            result = balances.save_customer(customer_id, str(payload.get('name') or ''),
                payload.get('panel_ids'), login_id or None)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        store.record_audit_event(actor_id=str(principal['account_id']), actor_role='root',
            action='billing.customer.save', resource_type='customer', resource_id=result['wallet']['account_id'],
            details={'panel_ids': [r['panel_id'] for r in result['wallet']['panels']]})
        return response(result)

    @app.post(prefix + '/api/v1/admin/billing/{account_id}/adjustments')
    def adjust(account_id: str, payload: dict, request: Request):
        principal = require_root(request)
        target = selected(principal, account_id)
        try:
            return response(balances.adjust(target, payload, str(principal['account_id'])))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
