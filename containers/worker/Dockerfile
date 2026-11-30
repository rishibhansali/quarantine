FROM python@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
COPY processor.py /processor.py
USER 65534:65534
ENTRYPOINT ["python", "-I", "/processor.py"]
