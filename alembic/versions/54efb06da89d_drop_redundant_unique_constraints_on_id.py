"""Drop redundant unique constraints on id

Revision ID: 54efb06da89d
Revises: 98c1dca3b7f4
Create Date: 2026-12-10 10:53:55.124452

"""

from typing import Sequence, Union

from alembic import op

revision: str = "54efb06da89d"
down_revision: Union[str, Sequence[str], None] = "98c1dca3b7f4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# d5e523d513bf and c7f339b17766 created these when the tables still declared
# id unique on top of the primary key. The tables no longer declare it.
constraints = {
    "domain": "domain_id_key",
    "entity": "entity_id_key",
    "route": "route_id_key",
}


def upgrade() -> None:
    """Upgrade schema."""
    for table, name in constraints.items():
        op.drop_constraint(name, table, type_="unique")


def downgrade() -> None:
    """Downgrade schema."""
    for table, name in constraints.items():
        op.create_unique_constraint(name, table, ["id"])
