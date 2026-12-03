FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
RUN useradd -m nodue && chown -R nodue /srv
USER nodue
EXPOSE 3000
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:3000/healthz')" || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "3000", "--proxy-headers", "--forwarded-allow-ips=*", "--workers", "2"]
