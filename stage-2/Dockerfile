FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PORT=8000 DATA_DIR=/data
WORKDIR /srv
COPY . /srv/
# Third-party dependencies (if any) are installed at build time only; run time has no network.
RUN if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; fi
RUN mkdir -p /data
VOLUME ["/data"]
EXPOSE 8000
CMD ["python", "-u", "app/main.py"]
