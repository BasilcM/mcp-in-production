FROM python:3.13-slim
RUN useradd --create-home --uid 10001 opsdesk
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY opsdesk/ opsdesk/
COPY runbooks/ runbooks/
USER opsdesk
ENV OPSDESK_STATE=/data HOST=0.0.0.0 PORT=8080
EXPOSE 8080
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz')"
CMD ["python", "-m", "opsdesk.http"]
