FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY cloud_soc.py ./
CMD ["python", "cloud_soc.py"]
