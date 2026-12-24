from typing import AsyncGenerator
from sqlalchemy.ext.asyncio import (
    AsyncAttrs,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from config import settings

# Build engine with driver-specific parameters
engine_kwargs = {"echo": False, "future": True}
if settings.DATABASE_URL.startswith("sqlite"):
    engine_kwargs["connect_args"] = {"check_same_thread": False}

engine = create_async_engine(settings.DATABASE_URL, **engine_kwargs)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


class Base(AsyncAttrs, DeclarativeBase):
    pass


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session


async def init_db() -> None:
    # Import models so they are registered with Base.metadata before create_all
    import logging
    import secrets
    import models  # noqa: F401
    from sqlalchemy import select

    logger = logging.getLogger("netscope.init")
    if not logger.handlers and not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Seed initial admin invite code if not already present
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(models.InviteCode).where(models.InviteCode.is_admin == True)
        )
        existing_admin_code = result.scalars().first()

        if not existing_admin_code:
            configured_code = settings.INITIAL_ADMIN_INVITE_CODE.strip() if settings.INITIAL_ADMIN_INVITE_CODE else None
            if configured_code:
                code_to_seed = configured_code
            else:
                code_to_seed = f"NETSCOPE-{secrets.token_hex(16).upper()}"
                logger.info("Generated initial admin invite code: %s", code_to_seed)

            admin_invite = models.InviteCode(
                code=code_to_seed,
                is_admin=True,
                is_used=False,
            )
            session.add(admin_invite)
            await session.commit()
