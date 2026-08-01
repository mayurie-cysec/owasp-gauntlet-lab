FROM python:3.12-slim

# iputils-ping is needed so the (intentionally vulnerable) diagnostics tool
# actually runs `ping` -- which is the sink for the command-injection challenge.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Provision the lab at build time (fresh random flags baked into the image).
# Pass --seed <n> by editing this line if you need reproducible flags.
RUN python build.py

WORKDIR /lab/app
EXPOSE 5000
CMD ["python", "app.py"]
