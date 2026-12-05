FROM python:3.13-slim-bookworm

WORKDIR /app
COPY agent.py coordinator.py round_io.py rq4_output.py fixture.json /app/
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
