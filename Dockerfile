# AutoSec AI — Developed by Hadi_X_Hacker | Powered by AutoSec AI Core
FROM python:3.11-slim

WORKDIR /app

# System deps: git (semgrep needs it for some rulesets), curl (to fetch trivy)
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy (official install script, pinned to a release line)
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin v0.53.0

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Never bake secrets into the image — ANTHROPIC_API_KEY is injected at runtime
ENV PYTHONUNBUFFERED=1
EXPOSE 8000

CMD ["uvicorn", "web.app:app", "--host", "0.0.0.0", "--port", "8000"]
