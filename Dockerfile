FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SILLO_ENV_FILE=
WORKDIR /app
COPY --from=ghcr.io/astral-sh/uv:0.5 /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY godeye ./godeye
ENV PATH="/app/.venv/bin:$PATH"
RUN useradd --system --no-create-home godeye
USER godeye
EXPOSE 8000
# The web process. Migrations (`sillo db:migrate`) and the scheduler (`sillo schedule:run`) are separate commands.
CMD ["uvicorn", "godeye.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4", "--proxy-headers"]
