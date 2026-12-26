FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
RUN --mount=type=bind,target=/src cd /src && \
    pip install --no-cache-dir --no-index --find-links=lab/single/wheels --require-hashes -r lab/dual/requirements.txt
WORKDIR /app/lab/single
COPY lastos*.py /app/
COPY qos/hq.py qos/policy.json /app/qos/
COPY lab/single/node.py lab/single/test.py lab/single/bench.py lab/single/paths.py ./
RUN chmod 644 /app/*.py /app/qos/* ./*.py && chmod 755 /app/lastos.py && ln -s /app/lastos.py /usr/local/bin/lastos
ENV PYTHONPATH=/app/lab/single PYTHONDONTWRITEBYTECODE=1
USER 65534
ENTRYPOINT ["python","-Bu","node.py"]
