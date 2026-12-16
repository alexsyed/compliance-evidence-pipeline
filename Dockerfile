FROM python:3.12-slim
RUN useradd --create-home --uid 10001 evidence
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY policies ./policies
RUN pip install --no-cache-dir .
USER evidence
ENV EVIDENCE_POLICIES=/app/policies \
    EVIDENCE_STORE=/evidence
VOLUME ["/evidence"]
EXPOSE 8793
CMD ["evidence", "serve", "--host", "0.0.0.0", "--port", "8793"]
