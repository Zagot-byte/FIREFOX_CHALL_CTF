FROM ubuntu:22.04

# Prevent interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# Update package lists and install dependencies in separate steps for better caching
RUN apt-get clean && \
    rm -rf /var/lib/apt/lists/* && \
    apt-get update

# Install required packages
RUN apt-get install -y --no-install-recommends \
    python3 \
    libnss3-tools \
    libnss3 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy all application files
COPY config.py .
COPY nss_loader.py .
COPY nss_crypto.py .
COPY stub_files.py .
COPY profile_builder.py .
COPY cli.py .
COPY make_firefox_chall.py .

# Create output directory
RUN mkdir -p /output

# Set the entrypoint to the main script
ENTRYPOINT ["python3", "cli.py"]

# Default help command
CMD ["--help"]
