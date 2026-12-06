"""The four supplier fields that art. 18 of Determinazione ACN 314287/2026 asks for.

Revision ID: 010_vendor_art18_fields
Revises: 009_final_report_anchor

Art. 18, c. 1 lists, for each relevant NIS supplier: a) the name; b) the tax
code (codice fiscale); c) the country of the registered office; d) the CPV
codes of the supplies (Regulation (EC) No 2195/2002); e) the relevance
criterion used. The vendors table had the name only. All four columns are
nullable: existing suppliers stay valid, and the export reports which fields
each one still lacks.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "010_vendor_art18_fields"
down_revision: Union[str, None] = "009_final_report_anchor"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("vendors", sa.Column("acn_codice_fiscale", sa.String(32), nullable=True))
    op.add_column("vendors", sa.Column("acn_paese_sede_legale", sa.String(2), nullable=True))
    op.add_column("vendors", sa.Column("acn_codici_cpv", postgresql.JSONB(), nullable=True))
    op.add_column("vendors", sa.Column("acn_criteri_rilevanza", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("vendors", "acn_criteri_rilevanza")
    op.drop_column("vendors", "acn_codici_cpv")
    op.drop_column("vendors", "acn_paese_sede_legale")
    op.drop_column("vendors", "acn_codice_fiscale")
