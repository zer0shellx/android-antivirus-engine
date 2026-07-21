# Backend container: the cloud threat-intelligence service (deliverable D3).
#
# One `docker build` produces a self-contained image that runs the same way on a
# laptop, a CI runner, or a server -- which is the whole point of D8's
# "operational deployment": no "install Python 3.12, make a venv, pip install,
# set these five env vars" preamble, just an image and a compose file.

FROM python:3.12-slim

# Faster, quieter, no .pyc clutter in the layer.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Dependencies first, as their own layer, so a code change does not reinstall
# them on every rebuild.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Then the application, the signed rule/signature bundles, and the templates.
COPY . .

# The database and the signing key are runtime state, not build artifacts: the
# database lives on a mounted volume so it survives a container replacement, and
# the key is injected as a secret. See docker-compose.yml.
ENV AVENGINE_DB_PATH=/data/avengine.db

EXPOSE 8000

# Generate a development signing key on first boot when none is provided, so a
# fresh clone runs from `docker compose up` with no manual key setup. The sed
# strips CRLF in case the script was checked out with Windows line endings.
RUN sed -i 's/\r$//' docker-entrypoint.sh && chmod +x docker-entrypoint.sh
ENTRYPOINT ["./docker-entrypoint.sh"]

# uvicorn on 0.0.0.0 so the port is reachable from outside the container.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
