FROM node:22-bookworm-slim AS frontend
WORKDIR /build
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SECURECONNECT_WEB_DB=/data/web.sqlite3
WORKDIR /app
COPY requirements-web.txt ./
RUN pip install --no-cache-dir -r requirements-web.txt \
    && useradd --system --uid 10001 --create-home secureconnect \
    && install -d -m 0750 -o secureconnect -g secureconnect /data
COPY secureconnect ./secureconnect
COPY run_web.py run_server.py ./
COPY --from=frontend /build/dist ./web/dist
USER secureconnect
EXPOSE 3000
CMD ["python", "run_web.py", "--host", "0.0.0.0", "--port", "3000"]
