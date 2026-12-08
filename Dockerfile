# syntax=docker/dockerfile:1
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    CISCO_DASHBOARD_STATE_DIR=/state

WORKDIR /app

RUN addgroup --system --gid 10001 dashboard \
    && adduser --system --uid 10001 --ingroup dashboard --no-create-home dashboard \
    && mkdir /state /switch-state /demo-dashboard-state \
    && chown dashboard:dashboard /state /switch-state /demo-dashboard-state

COPY requirements.txt ./
RUN python -m pip install --no-deps -r requirements.txt \
    && python -m pip check

COPY --chown=dashboard:dashboard . ./
RUN chmod 0755 /app/docker-entrypoint.sh

USER dashboard:dashboard
EXPOSE 8787

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["python", "-m", "app"]
