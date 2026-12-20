from celery import Celery
from app.core.config import settings

celery_app = Celery(
    "adapt_worker",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
)


@celery_app.task(name="app.core.celery_app.run_async_scan")
def run_async_scan(project_id: str):
    return {"status": "completed", "project_id": project_id}
