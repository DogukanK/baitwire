FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py seed.py ./
RUN mkdir /data
ENV STANDUP_DB=/data/standup.db PORT=3000
EXPOSE 3000
CMD ["python", "app.py"]
