FROM eclipse-temurin:17-jre-jammy

# Mise à jour des paquets OS (corrige des CVE de l'image de base) + curl pour le healthcheck
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Utilisateur non-root avec un UID fixe (Checkov CKV_DOCKER_3).
# L'UID numérique permet à Kubernetes de vérifier runAsNonRoot.
RUN groupadd -r -g 10001 appgroup && useradd -r -u 10001 -g appgroup appuser

WORKDIR /app
COPY target/*.jar app.jar
RUN chown -R appuser:appgroup /app
USER 10001

EXPOSE 8089

# Healthcheck (Checkov CKV_DOCKER_2).
# L'application est servie sous /student : la racine "/" renvoie 404, on teste donc la spec OpenAPI.
HEALTHCHECK --interval=30s --timeout=3s --start-period=60s --retries=3 \
  CMD curl -f http://localhost:8089/student/v3/api-docs || exit 1

ENTRYPOINT ["java", "-jar", "app.jar"]
