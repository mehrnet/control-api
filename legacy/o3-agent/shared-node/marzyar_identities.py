"""Read stable Marzyar VLESS identities from the owning panel database."""

import json
import sys
import uuid

from sqlalchemy import select

from app.db.base import SessionLocal
from app.db.models import Proxy, User


def read_identities(session):
    rows = session.execute(
        select(User.id, User.username, Proxy.settings)
        .join(Proxy, Proxy.user_id == User.id)
        .where(Proxy.type == "vless")
        .order_by(User.id)
    )
    identities = {}
    for db_user_id, username, settings in rows:
        if username in identities:
            raise ValueError("duplicate VLESS identity")
        identities[username] = {"db_user_id": db_user_id, "uuid": str(uuid.UUID(settings["id"]))}
    return identities


if __name__ == "__main__":
    with SessionLocal() as session:
        identities = read_identities(session)
    if sys.argv[1:] == ["--count"]:
        print(len(identities))
    elif not sys.argv[1:]:
        json.dump(identities, sys.stdout)
    else:
        raise SystemExit("usage: marzyar_identities.py [--count]")
