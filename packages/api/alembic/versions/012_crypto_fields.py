"""Post-quantum fields on suppliers and on BIA processes.

Revision ID: 012_crypto_fields
Revises: 011_board_decisions

Suppliers gain what governance item G-34 asks a contract to state: whether
the supplier's post-quantum migration roadmap was received and when, whether
the contract carries the clause, the migration date the supplier committed
to, and who bears the cost.

BIA processes gain `confidentiality_years`: how long the data of the process
must stay confidential. The EU PQC Coordinated Implementation Roadmap v1.1
(2025) counts 10 years or more as high quantum risk, to be protected by the
end of 2030 (sec. 4.2 and 5).

Every column is nullable or has a default: existing rows stay valid.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "012_crypto_fields"
down_revision: Union[str, None] = "011_board_decisions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("vendors", sa.Column("pqc_roadmap_received_on", sa.Date(), nullable=True))
    op.add_column(
        "vendors",
        sa.Column("pqc_contract_clause", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("vendors", sa.Column("pqc_migration_deadline", sa.Date(), nullable=True))
    op.add_column("vendors", sa.Column("pqc_cost_bearer", sa.String(20), nullable=True))
    op.add_column("business_processes", sa.Column("confidentiality_years", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("business_processes", "confidentiality_years")
    op.drop_column("vendors", "pqc_cost_bearer")
    op.drop_column("vendors", "pqc_migration_deadline")
    op.drop_column("vendors", "pqc_contract_clause")
    op.drop_column("vendors", "pqc_roadmap_received_on")
