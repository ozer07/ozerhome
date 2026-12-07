FROM python:3.12-slim
WORKDIR /app
COPY cloud_server.py .
ENV PORT=8080
ENV DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "cloud_server.py"]
