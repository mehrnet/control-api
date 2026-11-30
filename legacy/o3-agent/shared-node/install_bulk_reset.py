"""Install the shared quota hook in a supported panel source tree."""
import ast
from pathlib import Path


def patch(path, asynchronous):
    source = path.read_text()
    fn = next(node for node in ast.parse(source).body if getattr(node, "name", "") == "reset_all_users_data_usage")
    lines = source.splitlines(keepends=True)
    body = "".join(lines[fn.lineno - 1:fn.end_lineno])
    if "from app.db.o3_bulk_reset import record_bulk_reset" in body:
        return
    if asynchronous:
        old = "    await db.execute(reset_users)"
        new = """    from app.db.o3_bulk_reset import record_bulk_reset

    if db.get_bind().dialect.name in {"mysql", "mariadb"}:
        locked = await db.execute(user_ids.order_by(User.id).with_for_update())
        reset_ids = list(locked.scalars())
        for offset in range(0, len(reset_ids), 500):
            await db.execute(reset_users.where(User.id.in_(reset_ids[offset:offset + 500])))
    else:
        changed = await db.execute(reset_users.returning(User.id))
        reset_ids = list(changed.scalars())"""
        marker = "    await db.commit()"
        record = "    await db.run_sync(record_bulk_reset, reset_ids)\n"
    else:
        old = "    for dbuser in query.all():"
        new = """    from app.db.o3_bulk_reset import record_bulk_reset

    if db.get_bind().dialect.name == "sqlite":
        db.execute(User.__table__.update().where(User.id.is_(None)).values(used_traffic=0))
    reset_ids = []
    for dbuser in query.order_by(User.id).with_for_update().populate_existing().all():
        reset_ids.append(dbuser.id)"""
        marker = "    db.commit()"
        record = "    db.flush()\n    record_bulk_reset(db, reset_ids)\n"
    if body.count(old) != 1 or body.count(marker) != 1:
        raise ValueError(f"unsupported bulk-reset implementation in {path}")
    body = body.replace(old, new).replace(marker, record + marker)
    updated = "".join(lines[:fn.lineno - 1]) + body + "".join(lines[fn.end_lineno:])
    compile(updated, str(path), "exec")
    path.write_text(updated)


if __name__ == "__main__":
    root = Path("/code/app/db")
    asynchronous = (root / "crud/bulk.py").is_file()
    patch(root / ("crud/bulk.py" if asynchronous else "crud.py"), asynchronous)
