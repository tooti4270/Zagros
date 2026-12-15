import logging

from app import logger, scheduler
from app.db import GetDB, crud
from app.models.admin import Admin
from app.utils import report
from config import USER_AUTODELETE_INCLUDE_LIMITED_ACCOUNTS

SYSTEM_ADMIN = Admin(username='system', is_sudo=True, telegram_id=None, discord_webhook=None)


def remove_expired_users():
    with GetDB() as db:
        # Expired/limited past their window -> SOFT delete via the funnel
        # (crud.autodelete_expired_users routes through remove_users,
        # which is the funnel since Block B).
        deleted_users = crud.autodelete_expired_users(db, USER_AUTODELETE_INCLUDE_LIMITED_ACCOUNTS)

        for user in deleted_users:
            report.user_deleted(user.username, SYSTEM_ADMIN,
                                user_admin=Admin.model_validate(user.admin) if user.admin else None
                                )
            logger.log(logging.INFO, "Expired user %s deleted." % user.username)

        # Retention purge (§2.5 step 5): rows already soft-deleted past
        # their window are the only hard deletes in the system.
        purged_users = crud.purge_deleted_users(db)
        for user in purged_users:
            logger.log(logging.INFO, "Deleted user %s purged." % user.username)


scheduler.add_job(remove_expired_users, 'interval', coalesce=True, hours=6, max_instances=1)
