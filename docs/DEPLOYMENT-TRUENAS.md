# TrueNAS SCALE deployment (later)

This prototype has not been connected to the NAS. Build and validate locally first. For deployment, place the app and SQLite volume on a dataset, then attach the application container only to `homelab-manager-net` and set `DOCKER_API_URL=http://homelab-docker-proxy:2375`. Keep proxy permissions read-only (`POST=0`) and do not mount `/var/run/docker.sock`.

Expose the UI only through a trusted LAN/VPN or a reviewed reverse proxy. Configure NPM credentials only after a server-side secret-file integration is implemented; do not put tokens in compose YAML, browser storage, or logs. Back up the SQLite volume and test restore. Pin image versions for production and review update/rollback procedures.
