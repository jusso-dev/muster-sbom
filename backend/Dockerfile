# Stage 1: Build .NET 11 Native AOT binary
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang zlib1g-dev && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY src/SbomTracker.Api/SbomTracker.Api.csproj src/SbomTracker.Api/
RUN dotnet restore src/SbomTracker.Api/SbomTracker.Api.csproj

COPY src/SbomTracker.Api/ src/SbomTracker.Api/
RUN dotnet publish src/SbomTracker.Api/SbomTracker.Api.csproj \
    -c Release \
    -o /app/publish \
    /p:TreatWarningsAsErrors=true

# Stage 2: Minimal runtime-deps image matching .NET 11 glibc/ICU + git & scanner CLIs
FROM mcr.microsoft.com/dotnet/runtime-deps:11.0 AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*

# Install Syft, Trivy, and OSV-Scanner CLIs (best-effort multi-arch)
ARG TARGETARCH=amd64
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin || true
RUN curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin || true
RUN curl -sSfL "https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_linux_${TARGETARCH}" -o /usr/local/bin/osv-scanner \
    && chmod +x /usr/local/bin/osv-scanner || true

RUN useradd --create-home --uid 10001 sbomapp
WORKDIR /app
COPY --from=build /app/publish/SbomTracker.Api /app/SbomTracker.Api
COPY --from=build /app/publish/appsettings*.json /app/

RUN chown -R sbomapp:sbomapp /app
USER sbomapp

ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080

ENTRYPOINT ["/app/SbomTracker.Api"]
