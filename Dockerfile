FROM gcc:13 AS cpp-builder
WORKDIR /src/engine-cpp
COPY engine-cpp/Makefile engine-cpp/CMakeLists.txt ./
COPY engine-cpp/include ./include
COPY engine-cpp/src ./src
RUN make lib

FROM node:20-alpine AS frontend-builder
WORKDIR /src/frontend
COPY frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY frontend/tsconfig.json frontend/vite.config.ts frontend/index.html ./
COPY frontend/src ./src
RUN npx tsc --noEmit && npm run build

FROM python:3.12-slim AS runtime
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend/src \
    SECVAULT_NATIVE_LIB=/app/engine-cpp/build/libsecvault_core.so \
    SECVAULT_SCHEMA_PATH=/app/sql/schema.sql \
    SECVAULT_DB_PATH=/app/data/secvault.db \
    SECVAULT_FRONTEND_DIST=/app/frontend/dist

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY sql ./sql
COPY backend ./backend
COPY --from=cpp-builder /src/engine-cpp/build/libsecvault_core.so ./engine-cpp/build/libsecvault_core.so
COPY --from=frontend-builder /src/frontend/dist ./frontend/dist

RUN mkdir -p /app/data
EXPOSE 8000
CMD ["uvicorn", "secvault.app:app", "--host", "0.0.0.0", "--port", "8000"]
