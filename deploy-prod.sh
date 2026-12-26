#!/bin/bash
# ==============================================================================
# Ternline (CYBER ENGINE) Production Deployment Script for AWS EC2
# Bypasses Docker Compose buildx requirements by building natively with docker build
# ==============================================================================
set -e

echo "=========================================================="
echo " Ternline Production Deployment on AWS EC2"
echo "=========================================================="

# 0. Automatic pre-deployment snapshot if database is currently running
BACKUP_DIR="./backups"
if docker ps --format '{{.Names}}' 2>/dev/null | grep -q "^ternline_prod_db$"; then
  mkdir -p "${BACKUP_DIR}"
  TS=$(date +"%Y%m%d_%H%M%S")
  BF="${BACKUP_DIR}/pre_deploy_backup_${TS}.sql"
  echo "==> Taking automatic pre-deployment database backup to ${BF}..."
  if docker exec ternline_prod_db pg_dump -U postgres cyber_engine > "${BF}" 2>/dev/null; then
    if [ -s "${BF}" ]; then
      gzip -f "${BF}"
      echo "✔ Automatic database snapshot saved: ${BF}.gz"
    else
      rm -f "${BF}"
    fi
  fi
fi

# 1. Ensure .env.production exists
if [ ! -f .env.production ]; then
  if [ -f .env.production.example ]; then
    echo "[!] .env.production not found. Copying from .env.production.example..."
    cp .env.production.example .env.production
  else
    echo "[ERROR] .env.production not found!"
    exit 1
  fi
fi

# 2. Automatically sanitize .env.production (fix $ostNCc warnings, ensure strong >=32 char SECRET_KEY)
python3 - << 'EOF'
import re, secrets

env_path = ".env.production"
try:
    with open(env_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Clean out $ostNCc or unescaped interpolation artifacts
    content = content.replace("$ostNCc", "")

    # Ensure a cryptographically strong SECRET_KEY (>= 32 characters, no unescaped $)
    sec_match = re.search(r'^SECRET_KEY=(.*)$', content, re.MULTILINE)
    current_key = sec_match.group(1).strip() if sec_match else ""
    if not current_key or len(current_key) < 32 or "generate_with" in current_key or "insecure" in current_key or "$" in current_key:
        new_secret = secrets.token_hex(32)
        if sec_match:
            content = re.sub(r'^SECRET_KEY=.*$', f'SECRET_KEY={new_secret}', content, flags=re.MULTILINE)
        else:
            content += f'\nSECRET_KEY={new_secret}\n'
        print("[i] Automatically provisioned a secure 64-character SECRET_KEY in .env.production")

    # Ensure a cryptographically secure POSTGRES_PASSWORD
    pw_match = re.search(r'^POSTGRES_PASSWORD=(.*)$', content, re.MULTILINE)
    current_pw = pw_match.group(1).strip() if pw_match else ""
    if not current_pw or current_pw == "postgres_prod_password_change_me" or "password" in current_pw.lower():
        new_pw = secrets.token_hex(24)
        if pw_match:
            content = re.sub(r'^POSTGRES_PASSWORD=.*$', f'POSTGRES_PASSWORD={new_pw}', content, flags=re.MULTILINE)
        else:
            content += f'\nPOSTGRES_PASSWORD={new_pw}\n'
        print("[i] Automatically provisioned a secure POSTGRES_PASSWORD in .env.production")
        current_pw = new_pw

    # Detect dummy AWS RDS placeholder in DATABASE_URL and route to compose db service
    db_match = re.search(r'^DATABASE_URL=(.*)$', content, re.MULTILINE)
    if not db_match or not db_match.group(1).strip() or "xxxxxxxxx" in db_match.group(1) or "ternline-db" in db_match.group(1):
        content = re.sub(
            r'^DATABASE_URL=.*$',
            f'DATABASE_URL=postgresql+psycopg2://postgres:{current_pw}@db:5432/cyber_engine',
            content,
            flags=re.MULTILINE
        ) if db_match else content + f'\nDATABASE_URL=postgresql+psycopg2://postgres:{current_pw}@db:5432/cyber_engine\n'
        print("[i] Routed DATABASE_URL to local compose PostgreSQL service (db:5432)")

    # Detect dummy AWS ElastiCache placeholder in REDIS_URL and route to compose redis service
    redis_match = re.search(r'^REDIS_URL=(.*)$', content, re.MULTILINE)
    if redis_match and ("xxxxxx" in redis_match.group(1) or "clustercfg" in redis_match.group(1)):
        content = re.sub(
            r'^REDIS_URL=.*$',
            'REDIS_URL=redis://redis:6379/0',
            content,
            flags=re.MULTILINE
        )
        print("[i] Detected unconfigured ElastiCache placeholder; routed REDIS_URL to local compose Redis service (redis:6379)")

    with open(env_path, "w", encoding="utf-8") as f:
        f.write(content)
except Exception as e:
    print(f"[!] Warning while sanitizing {env_path}: {e}")
EOF

# 3. Build image directly with standard Docker daemon (does not require docker-buildx-plugin >= 0.17.0)
echo "==> Building backend Docker image natively..."
docker build -t ternline/backend:latest .

# 4. Bring up PostgreSQL 16, Redis 7+, and Ternline Backend
echo "==> Launching production containers via Docker Compose..."
docker compose -f docker-compose.prod.yml --env-file .env.production up -d

# 5. Wait for database migrations and Uvicorn server to bind
echo "==> Waiting for backend service initialization..."
deadline=$((SECONDS + 60))
healthy=false
while (( SECONDS < deadline )); do
  if curl --silent --fail --max-time 2 http://localhost:8000/health >/dev/null; then
    echo "✔ Backend is live and healthy!"
    healthy=true
    break
  fi
  sleep 1
done

# 6. Report readiness and collect diagnostics even if one diagnostic fails.
if [[ "$healthy" != true ]]; then
  echo "[ERROR] Backend readiness timed out. Container status and recent logs:" >&2
  docker compose -f docker-compose.prod.yml --env-file .env.production ps -a >&2 || true
  docker compose -f docker-compose.prod.yml --env-file .env.production logs --tail 30 backend db redis >&2 || true
  exit 1
fi
docker compose -f docker-compose.prod.yml --env-file .env.production ps

PUBLIC_IP=$(curl -s --connect-timeout 2 http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || echo "YOUR-EC2-PUBLIC-IP")

echo "=========================================================="
echo " Ternline Engine Deployment Complete!"
echo " Health Endpoint: http://${PUBLIC_IP}:8000/health"
echo " Web Control Room: http://${PUBLIC_IP}:8000/console"
echo " Ingestion API:    http://${PUBLIC_IP}:8000/v1/events"
echo "=========================================================="
