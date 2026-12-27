FROM python:3.15-slim
WORKDIR /opt/scanner
COPY pyproject.toml requirements.txt README.md LICENSE ./
COPY app/ app/
RUN python -m pip install --no-cache-dir .
USER 65532:65532
ENTRYPOINT ["cyber-hygiene"]
CMD ["--demo"]
