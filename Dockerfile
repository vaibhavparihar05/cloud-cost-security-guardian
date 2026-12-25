FROM python:3.12-slim
WORKDIR /app
COPY guardian ./guardian
COPY examples ./examples
RUN useradd --create-home guardian
USER guardian
ENTRYPOINT ["python", "-m", "guardian"]
CMD ["scan", "--demo"]
