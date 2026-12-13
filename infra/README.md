# infra — hạ tầng

| Thư mục | Nội dung |
|---|---|
| `docker/backend.Dockerfile` | Image cho mỗi dịch vụ backend (`--build-arg PACKAGE=duovault-app`…), chạy distroless, không root. |
| `compose/` | Docker Compose cho một VPS: PostgreSQL, app, token-broker, proxy, relay, Caddy. |
| `terraform/` | Hạ tầng OCI (chưa có). |

```bash
cd infra/compose
cp .env.example .env   # đặt POSTGRES_PASSWORD
docker compose up --build
curl http://localhost/v1/health          # app
curl http://localhost/proxy/v1/health    # proxy
```

Cần Docker (Docker Desktop, OrbStack hoặc Colima) để chạy trên máy. Trên VPS, image sẽ build sẵn trong CI cho `linux/arm64` thay vì build tại chỗ.
