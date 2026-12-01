"""audit_log is append-only in the database too (PostgreSQL)

The application already refuses to update or delete audit rows (ORM listeners). This adds the same rule inside
PostgreSQL, so a bug in raw SQL, a stray script or a compromised application credential cannot rewrite history.

Deliberate removal (retention or a legal erasure request) stays possible but explicit: inside one transaction run
    SET LOCAL app.audit_purge = 'on';  DELETE FROM audit_log WHERE ...;
UPDATE and TRUNCATE are never allowed. SQLite (tests, local quick start) is unaffected.

# destructive-ok: adds a restriction only; no running release updates or deletes audit rows, so a rollback is unaffected

Revision ID: 0015
Revises: 0014
"""
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("""
        CREATE FUNCTION audit_log_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' AND current_setting('app.audit_purge', true) = 'on' THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION 'audit_log is append-only (%)', TG_OP USING ERRCODE = 'integrity_constraint_violation';
        END
        $$
    """)
    op.execute("CREATE TRIGGER audit_log_no_update_delete BEFORE UPDATE OR DELETE ON audit_log "
               "FOR EACH ROW EXECUTE FUNCTION audit_log_guard()")
    op.execute("CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log "
               "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_guard()")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log")
    op.execute("DROP TRIGGER IF EXISTS audit_log_no_update_delete ON audit_log")
    op.execute("DROP FUNCTION IF EXISTS audit_log_guard()")
