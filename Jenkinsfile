pipeline {
    agent any

    // Jenkins tourne en local : GitHub ne peut pas lui envoyer de webhook, donc on garde le polling.
    triggers {
        pollSCM('H/2 * * * *')
    }

    tools {
        jdk 'JAVA_HOME'
        maven 'M2_HOME'
    }

    environment {
        DD_URL        = 'http://localhost:8081'
        DD_ENGAGEMENT = '1'

        // Image versionnee par build : chaque deploiement est tracable et reproductible.
        IMAGE     = 'anisbengaji/student-management'
        IMAGE_TAG = "${BUILD_NUMBER}"

        // Versions des outils figees (plus de :latest) : un build donne toujours le meme resultat.
        // Mettre a jour volontairement en verifiant les tags sur Docker Hub / ghcr.io.
        GITLEAKS_IMG = 'zricethezav/gitleaks:v8.18.0'
        GRYPE_IMG    = 'anchore/grype:v0.79.0'
        TRIVY_IMG    = 'aquasec/trivy:0.50.1'
        CHECKOV_IMG  = 'bridgecrew/checkov:3.2.0'
        ZAP_IMG      = 'ghcr.io/zaproxy/zaproxy:2.15.0'

        // L'application est servie sous /student (server.servlet.context-path).
        APP_URL = 'http://localhost:8089/student'
    }

    stages {
        // Scan de secrets : Gitleaks cherche mots de passe, cles API et tokens dans le code
        // et l'historique Git. Non bloquant ici (|| true), la decision est prise par la Security Gate.
        stage('Secrets Scan - Gitleaks') {
            steps {
                sh '''
                    docker run --rm -v "$WORKSPACE:/repo" "$GITLEAKS_IMG" \
                      detect --source /repo \
                      --report-format json --report-path /repo/gitleaks-report.json -v || true
                '''
            }
            post {
                always { archiveArtifacts artifacts: 'gitleaks-report.json', allowEmptyArchive: true }
            }
        }

        // Compilation Maven : produit le JAR Spring Boot, necessaire a l'analyse SCA qui suit.
        // Les tests sont sautes car le seul test (contextLoads) exige une base MySQL.
        stage('Build & Package') {
            steps {
                sh 'mvn clean package -DskipTests'
            }
        }

        // SCA : Grype analyse les dependances embarquees dans le JAR (Tomcat, Jackson, Spring...).
        stage('SCA - Grype (dependencies)') {
            steps {
                sh '''
                    docker run --rm -v "$WORKSPACE:/repo" "$GRYPE_IMG" \
                      /repo/target/student-management-0.0.1-SNAPSHOT.jar \
                      -o json --file /repo/grype-report.json || true
                '''
            }
            post {
                always { archiveArtifacts artifacts: 'grype-report.json', allowEmptyArchive: true }
            }
        }

        // SAST : SonarQube analyse le code source Java (failles, bugs, qualite).
        stage('SAST - SonarQube') {
            steps {
                withSonarQubeEnv('SonarQube') {
                    sh 'mvn verify org.sonarsource.scanner.maven:sonar-maven-plugin:sonar -DskipTests'
                }
            }
        }

        // Construction de l'image a partir du Dockerfile durci (UID fixe non-root, HEALTHCHECK).
        stage('Build Docker Image') {
            steps {
                sh 'docker build -t "$IMAGE:$IMAGE_TAG" .'
            }
        }

        // Scan d'image : Trivy cherche les CVE Critical/High dans l'image et son OS de base.
        stage('Image Scan - Trivy') {
            steps {
                sh '''
                    docker run --rm \
                      -v /var/run/docker.sock:/var/run/docker.sock \
                      -v trivy-cache:/root/.cache/trivy \
                      -v "$WORKSPACE:/repo" "$TRIVY_IMG" \
                      image --scanners vuln --severity CRITICAL,HIGH \
                      --timeout 15m \
                      --format json -o /repo/trivy-image-report.json \
                      "$IMAGE:$IMAGE_TAG" || true
                '''
            }
            post {
                always { archiveArtifacts artifacts: 'trivy-image-report.json', allowEmptyArchive: true }
            }
        }

        // Scan IaC : Checkov verifie le Dockerfile et les manifests Kubernetes.
        // Premier appel pour l'affichage dans les logs, second pour l'export JSON.
        stage('IaC Scan - Checkov') {
            steps {
                sh '''
                    docker run --rm -v "$WORKSPACE:/repo" "$CHECKOV_IMG" \
                      -d /repo --framework dockerfile kubernetes secrets --compact -o cli || true
                    docker run --rm -v "$WORKSPACE:/repo" "$CHECKOV_IMG" \
                      -d /repo --framework dockerfile kubernetes secrets -o json \
                      > "$WORKSPACE/checkov-results.json" 2>/dev/null || true
                '''
            }
            post {
                always { archiveArtifacts artifacts: 'checkov-results.json', allowEmptyArchive: true }
            }
        }

        // Demarre l'application et sa base MySQL pour le test dynamique.
        // Les mots de passe viennent de credentials Jenkins, jamais du depot.
        stage('Run Containers') {
            steps {
                withCredentials([
                    string(credentialsId: 'mysql-root-password', variable: 'MYSQL_ROOT_PASSWORD'),
                    string(credentialsId: 'mysql-app-password',  variable: 'MYSQL_APP_PASSWORD')
                ]) {
                    sh '''
                        docker compose down || true
                        docker compose up -d
                    '''
                }
            }
        }

        // DAST : attend que l'application reponde, puis OWASP ZAP teste chaque endpoint de l'API
        // a partir de sa specification OpenAPI (Springdoc), au lieu d'un simple scan de la racine.
        stage('DAST - OWASP ZAP') {
            steps {
                sh '''
                    echo "Waiting for the app to be ready..."
                    for i in $(seq 1 30); do
                      if curl -sf "$APP_URL/v3/api-docs" > /dev/null; then echo "App is up"; break; fi
                      [ "$i" -eq 30 ] && { echo "App did not start"; docker compose logs spring-app; exit 1; }
                      sleep 5
                    done

                    mkdir -p "$WORKSPACE/zap-out"
                    chmod 777 "$WORKSPACE/zap-out"
                    docker run --rm --network host \
                      -v "$WORKSPACE/zap-out:/zap/wrk:rw" \
                      "$ZAP_IMG" zap-api-scan.py \
                      -t "$APP_URL/v3/api-docs" -f openapi \
                      -J zap-report.json -r zap-report.html -x zap-report.xml || true
                '''
            }
            post {
                always { archiveArtifacts artifacts: 'zap-out/zap-report.*', allowEmptyArchive: true }
            }
        }

        // Centralisation : envoie chaque rapport de scan a DefectDojo via son API (un appel par outil).
        stage('Upload to DefectDojo') {
            steps {
                withCredentials([string(credentialsId: 'defectdojo-api-key', variable: 'DD_TOKEN')]) {
                    sh '''
                        URL="$DD_URL/api/v2/import-scan/"
                        push() {  # $1=scan_type  $2=file  $3=test_title
                          echo "--> $3"
                          [ -f "$2" ] || { echo "   (fichier absent: $2)"; return; }
                          code=$(curl -s -o /tmp/dd_resp.json -w "%{http_code}" -X POST "$URL" \
                            -H "Authorization: Token $DD_TOKEN" \
                            -F "scan_type=$1" -F "engagement=$DD_ENGAGEMENT" -F "file=@$2" \
                            -F "test_title=$3" -F "active=true" -F "verified=false" \
                            -F "close_old_findings=true")
                          echo "   HTTP $code"
                          [ "$code" = "201" ] || cat /tmp/dd_resp.json
                        }
                        push "Gitleaks Scan" "$WORKSPACE/gitleaks-report.json"     "Gitleaks"
                        push "Anchore Grype" "$WORKSPACE/grype-report.json"        "Grype - Dependencies"
                        push "Trivy Scan"    "$WORKSPACE/trivy-image-report.json"  "Trivy - Image"
                        push "ZAP Scan"      "$WORKSPACE/zap-out/zap-report.xml"   "OWASP ZAP"
                        push "Checkov Scan"  "$WORKSPACE/checkov-results.json"     "Checkov"
                    '''
                }
            }
        }

        // Quality gate : compte les findings actifs Critical et High dans DefectDojo.
        // S'il en reste au moins un (CVSS >= 7), le pipeline est bloque et rien n'est publie ni deploye.
        // Les vulnerabilites acceptees via Risk Acceptance sont inactives et ne sont pas comptees.
        stage('Security Gate - DefectDojo') {
            steps {
                withCredentials([string(credentialsId: 'defectdojo-api-key', variable: 'DD_TOKEN')]) {
                    sh '''
                        API="$DD_URL/api/v2/findings/"
                        count() {
                          curl -s -G "$API" -H "Authorization: Token $DD_TOKEN" \
                            --data-urlencode "test__engagement=$DD_ENGAGEMENT" \
                            --data-urlencode "active=true" \
                            --data-urlencode "severity=$1" \
                            | python3 -c "import sys,json;print(json.load(sys.stdin)['count'])"
                        }
                        CRIT=$(count Critical)
                        HIGH=$(count High)
                        echo "=============== SECURITY GATE ==============="
                        echo " Findings Critical : $CRIT"
                        echo " Findings High     : $HIGH"
                        echo " Seuil de blocage  : CVSS >= 7 (Critical + High)"
                        echo "============================================="
                        if [ "$CRIT" -gt 0 ] || [ "$HIGH" -gt 0 ]; then
                          echo " GATE: BLOQUE - deploiement interdit"
                          exit 1
                        fi
                        echo " GATE: PASSE"
                    '''
                }
            }
        }

        // Publication sur DockerHub, uniquement si la Security Gate est passee.
        // --password-stdin : le mot de passe n'apparait jamais dans la ligne de commande.
        stage('Push to DockerHub') {
            steps {
                withCredentials([usernamePassword(credentialsId: 'dockerhub-credentials',
                                                  usernameVariable: 'DH_USER', passwordVariable: 'DH_PASS')]) {
                    sh '''
                        echo "$DH_PASS" | docker login -u "$DH_USER" --password-stdin
                        docker tag "$IMAGE:$IMAGE_TAG" "$IMAGE:latest"
                        docker push "$IMAGE:$IMAGE_TAG"
                        docker push "$IMAGE:latest"
                        docker logout
                    '''
                }
            }
        }

        // Deploiement sur Kubernetes (namespace devops).
        // Les Secrets sont crees depuis les credentials Jenkins : ils ne sont jamais stockes dans Git.
        stage('Deploy to Kubernetes') {
            steps {
                withCredentials([
                    string(credentialsId: 'mysql-root-password', variable: 'MYSQL_ROOT_PASSWORD'),
                    string(credentialsId: 'mysql-app-password',  variable: 'MYSQL_APP_PASSWORD')
                ]) {
                    sh '''
                        kubectl create secret generic mysql-secret -n devops \
                          --from-literal=MYSQL_ROOT_PASSWORD="$MYSQL_ROOT_PASSWORD" \
                          --from-literal=MYSQL_PASSWORD="$MYSQL_APP_PASSWORD" \
                          --dry-run=client -o yaml | kubectl apply -f -

                        kubectl create secret generic spring-secret -n devops \
                          --from-literal=SPRING_DATASOURCE_USERNAME=studentapp \
                          --from-literal=SPRING_DATASOURCE_PASSWORD="$MYSQL_APP_PASSWORD" \
                          --dry-run=client -o yaml | kubectl apply -f -

                        kubectl apply -f mysql-deployment.yaml -n devops
                        kubectl apply -f spring-deployment.yaml -n devops

                        # Deploie exactement l'image qui a passe la Security Gate.
                        kubectl set image deployment/spring-app spring-app="$IMAGE:$IMAGE_TAG" -n devops
                        kubectl rollout status deployment/spring-app -n devops --timeout=180s
                    '''
                }
            }
        }
    }

    post {
        failure {
            withCredentials([string(credentialsId: 'slack-webhook', variable: 'HOOK')]) {
                sh '''
                    curl -s -X POST -H 'Content-type: application/json' \
                      --data "{\\"text\\":\\":red_circle: Pipeline ${JOB_NAME} #${BUILD_NUMBER} en echec (Security Gate ou etape du pipeline). ${BUILD_URL}\\"}" \
                      "$HOOK"
                '''
            }
        }
        success {
            withCredentials([string(credentialsId: 'slack-webhook', variable: 'HOOK')]) {
                sh '''
                    curl -s -X POST -H 'Content-type: application/json' \
                      --data "{\\"text\\":\\":white_check_mark: Pipeline ${JOB_NAME} #${BUILD_NUMBER} reussi - image ${IMAGE}:${IMAGE_TAG} deployee. ${BUILD_URL}\\"}" \
                      "$HOOK"
                '''
            }
        }
        always {
            // Nettoie les conteneurs de test pour ne pas laisser la base tourner apres le build.
            sh 'docker rm -f mysql-db student-management || true'
        }
    }
}
