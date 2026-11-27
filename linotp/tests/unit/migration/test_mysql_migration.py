#
#    LinOTP - the open source solution for two factor authentication
#    Copyright (C) 2019-     netgo software GmbH
#
#    This file is part of LinOTP server.
#
#    This program is free software: you can redistribute it and/or
#    modify it under the terms of the GNU Affero General Public
#    License, version 3, as published by the Free Software Foundation.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU Affero General Public License for more details.
#
#    You should have received a copy of the
#               GNU Affero General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.
#
#
#    E-mail: info@linotp.de
#    Contact: www.linotp.org
#    Support: www.linotp.de
#
"""Run the MySQL latin1 to utf8 migration against a real MySQL database."""

import pytest
from sqlalchemy import create_engine, text

from linotp.model.migrate import MYSQL_Migration


@pytest.fixture
def mysql_engine(sqlalchemy_uri):
    if not sqlalchemy_uri.startswith("mysql"):
        pytest.skip("needs a MySQL/MariaDB database (--database-uri)")

    engine = create_engine(sqlalchemy_uri)
    try:
        yield engine
    finally:
        with engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS Config"))
        engine.dispose()


@pytest.fixture
def latin1_config_table(mysql_engine):
    """A LinOTP 2.x style Config table: latin1 columns holding utf8 bytes."""
    with mysql_engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS Config"))
        connection.execute(
            text(
                "CREATE TABLE Config (Name varchar(100), Value varchar(200),"
                " Description varchar(200)) DEFAULT CHARSET=latin1"
            )
        )
        connection.execute(
            text(
                "INSERT INTO Config VALUES"
                " ('k', CAST(CONVERT('Müller' USING utf8mb4) AS BINARY), 'd')"
            )
        )


@pytest.mark.usefixtures("latin1_config_table")
def test_latin1_table_and_data_end_up_utf8(mysql_engine):
    migration = MYSQL_Migration(mysql_engine)

    migrated_tables = migration.migrate_schema()
    migration.migrate_data(migrated_tables)

    assert migrated_tables == ["Config"]

    # read back on a new connection: the conversion must be persisted
    with mysql_engine.connect() as connection:
        table_definition = connection.execute(
            text("SHOW CREATE TABLE Config")
        ).fetchone()[1]
        value = connection.execute(text("SELECT Value FROM Config")).scalar()

    table_options = table_definition.rpartition(")")[2]
    assert "CHARSET=utf8mb4" in table_options
    assert value == "Müller"
