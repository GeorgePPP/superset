# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Regression tests for dataset ownership transfer authorization.

A non-owner Alpha user must not be able to reassign dataset owners,
even if the general edit-permission check (``raise_for_ownership``)
is relaxed in the future.
"""

from unittest.mock import MagicMock

import pytest
from flask import g
from flask_appbuilder.security.sqla.models import Role, User
from pytest_mock import MockerFixture

from superset.commands.dataset.exceptions import DatasetForbiddenError
from superset.commands.dataset.update import UpdateDatasetCommand


def _make_user(user_id: int, username: str, role_name: str) -> User:
    """Create a minimal User object with a single role."""
    user = User()
    user.id = user_id
    user.username = username
    role = Role()
    role.name = role_name
    user.roles = [role]
    return user


def test_non_owner_alpha_cannot_transfer_ownership(
    mocker: MockerFixture,
    app_context: None,
) -> None:
    """Non-owner Alpha user is rejected when trying to change owners.

    Regression: with the general ``raise_for_ownership`` check mocked out,
    the ownership-transfer gate must still block the request.
    """
    owner = _make_user(1, "owner_user", "Alpha")
    non_owner = _make_user(2, "alpha_user", "Alpha")

    mock_dataset = MagicMock()
    mock_dataset.id = 1
    mock_dataset.owners = [owner]

    mock_dao = mocker.patch("superset.commands.dataset.update.DatasetDAO")
    mock_dao.find_by_id.return_value = mock_dataset
    mock_dao.validate_update_uniqueness.return_value = True
    mock_dao.update.return_value = mock_dataset

    # Allow the general ownership check to pass so we isolate the
    # ownership-transfer gate.
    mocker.patch(
        "superset.commands.dataset.update.security_manager.raise_for_ownership",
    )

    # Simulate a non-admin user.
    mocker.patch(
        "superset.commands.dataset.update.security_manager.is_admin",
        return_value=False,
    )

    # Mock owner resolution so compute_owners succeeds if reached.
    mocker.patch(
        "superset.commands.utils.security_manager.get_user_by_id",
        return_value=non_owner,
    )
    mocker.patch(
        "superset.commands.utils.security_manager.is_admin",
        return_value=False,
    )
    mocker.patch(
        "superset.commands.utils.get_user_id",
        return_value=non_owner.id,
    )

    g.user = non_owner

    with pytest.raises(DatasetForbiddenError):
        UpdateDatasetCommand(1, {"owners": [2]}).run()


def test_owner_can_transfer_ownership(
    mocker: MockerFixture,
    app_context: None,
) -> None:
    """A current owner is allowed to change the owners list."""
    owner = _make_user(1, "owner_user", "Alpha")

    mock_dataset = MagicMock()
    mock_dataset.id = 1
    mock_dataset.owners = [owner]

    mock_dao = mocker.patch("superset.commands.dataset.update.DatasetDAO")
    mock_dao.find_by_id.return_value = mock_dataset
    mock_dao.validate_update_uniqueness.return_value = True
    mock_dao.update.return_value = mock_dataset

    mocker.patch(
        "superset.commands.dataset.update.security_manager.raise_for_ownership",
    )
    mocker.patch(
        "superset.commands.dataset.update.security_manager.is_admin",
        return_value=False,
    )
    mocker.patch(
        "superset.commands.utils.security_manager.get_user_by_id",
        return_value=owner,
    )
    mocker.patch(
        "superset.commands.utils.security_manager.is_admin",
        return_value=False,
    )
    mocker.patch(
        "superset.commands.utils.get_user_id",
        return_value=owner.id,
    )

    g.user = owner

    # Should NOT raise — owner is allowed to transfer.
    result = UpdateDatasetCommand(1, {"owners": [1]}).run()
    assert result == mock_dataset


def test_admin_can_transfer_ownership(
    mocker: MockerFixture,
    app_context: None,
) -> None:
    """Admin user is always allowed to change the owners list."""
    admin = _make_user(99, "admin_user", "Admin")
    new_owner = _make_user(2, "new_owner", "Alpha")

    mock_dataset = MagicMock()
    mock_dataset.id = 1
    mock_dataset.owners = []

    mock_dao = mocker.patch("superset.commands.dataset.update.DatasetDAO")
    mock_dao.find_by_id.return_value = mock_dataset
    mock_dao.validate_update_uniqueness.return_value = True
    mock_dao.update.return_value = mock_dataset

    mocker.patch(
        "superset.commands.dataset.update.security_manager.raise_for_ownership",
    )
    mocker.patch(
        "superset.commands.dataset.update.security_manager.is_admin",
        return_value=True,
    )
    mocker.patch(
        "superset.commands.utils.security_manager.get_user_by_id",
        return_value=new_owner,
    )
    mocker.patch(
        "superset.commands.utils.security_manager.is_admin",
        return_value=True,
    )
    mocker.patch(
        "superset.commands.utils.get_user_id",
        return_value=admin.id,
    )

    g.user = admin

    # Should NOT raise — admin is always allowed.
    result = UpdateDatasetCommand(1, {"owners": [2]}).run()
    assert result == mock_dataset


def test_no_ownership_change_skips_transfer_check(
    mocker: MockerFixture,
    app_context: None,
) -> None:
    """When owners field is absent the transfer check is skipped."""
    non_owner = _make_user(2, "alpha_user", "Alpha")

    mock_dataset = MagicMock()
    mock_dataset.id = 1
    mock_dataset.owners = []

    mock_dao = mocker.patch("superset.commands.dataset.update.DatasetDAO")
    mock_dao.find_by_id.return_value = mock_dataset
    mock_dao.validate_update_uniqueness.return_value = True
    mock_dao.update.return_value = mock_dataset

    mocker.patch(
        "superset.commands.dataset.update.security_manager.raise_for_ownership",
    )
    mocker.patch(
        "superset.commands.dataset.update.security_manager.is_admin",
        return_value=False,
    )
    mocker.patch(
        "superset.commands.utils.security_manager.is_admin",
        return_value=False,
    )
    mocker.patch(
        "superset.commands.utils.get_user_id",
        return_value=non_owner.id,
    )

    g.user = non_owner

    # Updating description only — should succeed even for non-owners.
    result = UpdateDatasetCommand(1, {"description": "updated"}).run()
    assert result == mock_dataset
