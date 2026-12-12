#!/bin/bash
# Update and install Docker, Docker Compose, and Git
apt-get update -y
apt-get install -y docker.io docker-compose git

# Start and enable Docker service
systemctl start docker
systemctl enable docker

# Clone the cloud-log-aggregator repository
git clone https://github.com/your-username/cloud-log-aggregator.git /opt/nexus
cd /opt/nexus

# Build and start the Docker containers
docker-compose up -d