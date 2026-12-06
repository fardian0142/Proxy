import asyncio
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - [MAIN] - %(levelname)s - %(message)s"
)
logger = logging.getLogger("main")


async def run_all():
    import telegram_extractor
    import site_extractor

    logger.info("=" * 50)
    logger.info("Starting Telegram extractor...")
    logger.info("=" * 50)
    try:
        await telegram_extractor.run()
    except Exception as e:
        logger.exception(f"Telegram extractor failed: {e}")

    logger.info("=" * 50)
    logger.info("Starting Site extractor...")
    logger.info("=" * 50)
    try:
        await site_extractor.run()
    except Exception as e:
        logger.exception(f"Site extractor failed: {e}")

    logger.info("=" * 50)
    logger.info("All extractors completed.")
    logger.info("=" * 50)


if __name__ == "__main__":
    asyncio.run(run_all())
