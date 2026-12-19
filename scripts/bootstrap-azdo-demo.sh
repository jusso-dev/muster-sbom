#!/usr/bin/env bash
set -euo pipefail

# Provisions 3 multi-ecosystem Azure DevOps projects & repositories with real manifests/lockfiles
# in an existing Azure DevOps organization (e.g. https://dev.azure.com/yumait-au).
# Usage: ./scripts/bootstrap-azdo-demo.sh https://dev.azure.com/<org-name>

ORG_URL="${1:?Usage: $0 https://dev.azure.com/<org-name>}"
ORG_URL="${ORG_URL%/}"

echo "Bootstrapping multi-ecosystem Azure DevOps projects in ${ORG_URL}..."
az devops configure --defaults organization="${ORG_URL}"

TOKEN="$(az account get-access-token --resource 499b84ac-1321-427f-aa17-267ca6975798 --query accessToken -o tsv)"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

create_and_seed_repo() {
  local project="$1"
  local repo="$2"
  local desc="$3"
  local seed_fn="$4"

  echo "==> Ensuring project '${project}'..."
  az devops project show --project "${project}" --organization "${ORG_URL}" >/dev/null 2>&1 || \
    az devops project create --name "${project}" --description "${desc}" --visibility private --source-control git --organization "${ORG_URL}" >/dev/null

  echo "==> Ensuring repository '${project}/${repo}'..."
  az repos show --project "${project}" --repository "${repo}" --organization "${ORG_URL}" >/dev/null 2>&1 || \
    az repos create --name "${repo}" --project "${project}" --organization "${ORG_URL}" >/dev/null

  local work="${TMPDIR}/${project}-${repo}"
  mkdir -p "${work}"
  (
    cd "${work}"
    git init -b main >/dev/null
    git config user.name "Muster Bootstrap"
    git config user.email "muster-bootstrap@yumait.au"
    "$seed_fn"
    git add -A
    git commit -m "chore: initial multi-ecosystem manifests for Muster SBOM scanning" >/dev/null
    git -c "http.extraheader=AUTHORIZATION: Bearer ${TOKEN}" push --force "${ORG_URL}/${project}/_git/${repo}" main:refs/heads/main
  )
}

seed_core_platform() {
  cat > EdgeGateway.csproj <<'EOF'
<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="System.Text.Json" Version="8.0.4" />
    <PackageReference Include="Npgsql" Version="8.0.3" />
  </ItemGroup>
</Project>
EOF
  cat > package.json <<'EOF'
{
  "name": "edge-gateway-portal",
  "version": "1.0.0",
  "dependencies": {
    "express": "4.19.2",
    "lodash": "4.17.20",
    "axios": "1.6.0"
  }
}
EOF
  cat > go.mod <<'EOF'
module yumait.au/edge-gateway/sidecar

go 1.22

require (
	golang.org/x/net v0.23.0
	golang.org/x/crypto v0.21.0
)
EOF
  cat > Dockerfile <<'EOF'
FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY . .
EOF
}

seed_fintech_payments() {
  cat > pom.xml <<'EOF'
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>au.yumait.payments</groupId>
  <artifactId>payments-settlement-service</artifactId>
  <version>2.1.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.17.0</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.15.2</version>
    </dependency>
  </dependencies>
</project>
EOF
  cat > Cargo.toml <<'EOF'
[package]
name = "settlement-crypto-worker"
version = "0.4.0"
edition = "2021"

[dependencies]
openssl = "0.10.64"
serde = "1.0.210"
tokio = "1.38.0"
EOF
}

seed_data_ml() {
  cat > requirements.txt <<'EOF'
urllib3==2.0.7
requests==2.31.0
cryptography==42.0.5
fastapi==0.111.0
jinja2==3.1.3
EOF
  cat > composer.json <<'EOF'
{
  "name": "yumait/reporting-bridge",
  "require": {
    "symfony/http-foundation": "6.4.3",
    "guzzlehttp/guzzle": "7.8.1"
  }
}
EOF
  cat > Gemfile <<'EOF'
source 'https://rubygems.org'
gem 'rack', '3.0.8'
gem 'nokogiri', '1.16.2'
EOF
}

create_and_seed_repo "CorePlatform" "edge-api-gateway" "Yuma IT Core Platform edge API gateway and sidecars" seed_core_platform
create_and_seed_repo "FinTech" "payments-settlement-service" "Yuma IT Payments settlement and crypto workers" seed_fintech_payments
create_and_seed_repo "DataScience" "fraud-scoring-pipeline" "Yuma IT ML fraud scoring and reporting pipelines" seed_data_ml

echo "Done! All 3 Azure DevOps projects and repositories are ready at ${ORG_URL}."
