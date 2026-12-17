# Test EV: Josev (SwitchEV iso15118) 0.31.2 with the harness patch
# (patches/README.md); EXI codec runs on Java.
FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends default-jre-headless iproute2 patch \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir iso15118==0.31.2 aiofile typing_extensions  # aiofile: imported, not declared
COPY patches/ /ev/patches/
RUN patch -p1 -d "$(python -c 'import site; print(site.getsitepackages()[0])')" \
      < /ev/patches/josev-0.31.2-chargetronic.patch
WORKDIR /ev
COPY evcc_config.json entrypoint.sh run.py oem_cert.py ./
COPY tests/ ./tests/
ENV NETWORK_INTERFACE=eth0 PKI_PATH=/ev/pki/ EVCC_CONFIG_PATH=/ev/evcc_config.json LOG_LEVEL=INFO
ENTRYPOINT ["sh", "/ev/entrypoint.sh"]
