FROM python:3.12-slim
RUN pip install --no-cache-dir "pymodbus==3.7.4"
COPY peer.py /peer.py
ENTRYPOINT ["python", "/peer.py"]
