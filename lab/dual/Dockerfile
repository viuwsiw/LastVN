FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS build
RUN --mount=type=bind,target=/src cd /src && \
    pip install --no-cache-dir --no-index --find-links=lab/dual/wheels --require-hashes -r lab/dual/requirements.txt && \
    mkdir /app && cp lastos*.py lab/dual/node.py lab/dual/pending.sql /app && chmod 644 /app/* && \
    ln -s /app/lastos.py /usr/local/bin/lastos && chmod +x /app/lastos.py
FROM scratch
COPY --from=build --exclude=usr/lib/x86_64-linux-gnu/perl* --exclude=usr/share/doc --exclude=usr/share/man --exclude=usr/local/include --exclude=usr/local/lib/python3.13/site-packages/pip* --exclude=usr/local/lib/python3.13/test --exclude=usr/share/perl* --exclude=usr/lib/apt --exclude=var/lib/apt / /
ENV PATH=/usr/local/bin:/usr/bin:/bin
WORKDIR /app
USER 65534
ENTRYPOINT ["python","-Bu","node.py"]
