FROM python:3.11-slim

RUN pip install docker requests

WORKDIR /app

COPY detector.py .

CMD ["python", "-u", "detector.py"]
