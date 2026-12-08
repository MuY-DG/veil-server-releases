# Veil Server Releases

Public server distribution repository for Veil (VPS one-line installer, static decoy site, offline bundles, Docker Compose & OpenResty templates; no source code).

## 1. One-Line VPS Server Install (Recommended)

Overseas VPS (direct GitHub):

```bash
bash -c "$(curl -sSL https://raw.githubusercontent.com/MuY-DG/veil-server-releases/main/install-server.sh)"
```

Mainland China / GitHub-restricted servers (mirror accelerated + domestic DoH DNS):

```bash
bash -c "$(curl -fsSL https://edgeone.gh-proxy.org/https://raw.githubusercontent.com/MuY-DG/veil-server-releases/main/install-server.sh)" -- --cn
```

## 2. Pure Offline VPS Install (Air-Gapped)

Download `veil-server-offline-v1.0.1-linux-<arch>.tar.gz` from [Releases](https://github.com/MuY-DG/veil-server-releases/releases), upload to your VPS, and run:

```bash
tar -xzf veil-server-offline-v1.0.1-linux-amd64.tar.gz
cd veil-server-offline-v1.0.1-linux-amd64
sudo bash install-server.sh --offline --mode nodomain --address <VPS_IP> --name "Offline-1"
```

## 3. Docker Compose Install

```bash
curl -fsSLO https://raw.githubusercontent.com/MuY-DG/veil-server-releases/main/docker-compose.yml
printf 'VEIL_DOMAIN=us1.example.com\nVEIL_NODE_NAME=US-Docker-1\n' > .env
docker compose up -d
docker compose logs veil-server
```

- Container Image: `ghcr.io/muy-dg/veil-server:latest` (`linux/amd64`, `linux/arm64`)
- Desktop & Android Clients: [`MuY-DG/veil-client-releases`](https://github.com/MuY-DG/veil-client-releases/releases)
