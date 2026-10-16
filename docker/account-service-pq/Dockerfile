FROM python:3.12-slim

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       build-essential git cmake ninja-build libssl-dev libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# liboqs-python compila la libreria C al primo import: farlo qui (build
# dell'immagine) invece che al runtime del container, altrimenti ogni
# avvio del pod impiegherebbe minuti prima di superare i probe.
RUN python3 -c "import oqs"

COPY app.py .

EXPOSE 8081
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8081"]
