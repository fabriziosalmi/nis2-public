"""Register of decisions taken by the management bodies.

Revision ID: 011_board_decisions
Revises: 010_vendor_art18_fields

D.Lgs 138/2024, art. 23 makes the management bodies approve how the
risk-management measures are implemented and oversee them; the ACN baseline
measures (Determinazione 379907/2025) ask for their approval in eight measures.
Nothing in the platform kept the date of any approval. This table does.

Append-only for the application role: UPDATE and DELETE are revoked from
nis2_app when that role exists, the same treatment audit_logs has. Deleting the
organization still removes the rows through ON DELETE CASCADE, which the
foreign-key machinery runs regardless of the revoked privileges.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "011_board_decisions"
down_revision: Union[str, None] = "010_vendor_art18_fields"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Same predicate as app.database._RLS_PREDICATE (active organization only).
RLS_PREDICATE = "(organization_id::text = current_setting('app.current_org_id', true))"


def upgrade() -> None:
    op.create_table(
        "board_decisions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("decided_on", sa.Date(), nullable=False),
        sa.Column("body", sa.String(255), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("title", sa.String(512), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("minutes_ref", sa.String(255), nullable=True),
        sa.Column("governance_items", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("acn_measures", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column(
            "recorded_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        # No self-referencing foreign key: its check needs UPDATE on the table,
        # which the application role does not have (see app/models/board_decision.py).
        sa.Column("supersedes_id", postgresql.UUID(as_uuid=True), nullable=True, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_board_decisions_id", "board_decisions", ["id"])
    op.create_index("ix_board_decisions_organization_id", "board_decisions", ["organization_id"])
    op.create_index("ix_board_decisions_decided_on", "board_decisions", ["decided_on"])

    op.execute("ALTER TABLE board_decisions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE board_decisions FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON board_decisions "
        f"USING {RLS_PREDICATE} WITH CHECK {RLS_PREDICATE}"
    )
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nis2_app') THEN "
        "REVOKE UPDATE, DELETE ON board_decisions FROM nis2_app; "
        "END IF; END $$"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON board_decisions")
    op.drop_index("ix_board_decisions_decided_on", table_name="board_decisions")
    op.drop_index("ix_board_decisions_organization_id", table_name="board_decisions")
    op.drop_index("ix_board_decisions_id", table_name="board_decisions")
    op.drop_table("board_decisions")
