# Serverless Azure Functions container for Muster (Timer + HTTP triggers + Syft/Trivy/OSV-Scanner)
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /src
COPY src/SbomTracker.Api/SbomTracker.Api.csproj src/SbomTracker.Api/
COPY src/SbomTracker.Functions/SbomTracker.Functions.csproj src/SbomTracker.Functions/
RUN dotnet restore src/SbomTracker.Functions/SbomTracker.Functions.csproj
COPY src/ src/
RUN dotnet publish src/SbomTracker.Functions/SbomTracker.Functions.csproj -c Release -o /home/site/wwwroot

FROM mcr.microsoft.com/azure-functions/dotnet-isolated:4-dotnet-isolated10.0 AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git && rm -rf /var/lib/apt/lists/*
COPY scripts/install-scanners.sh /tmp/install-scanners.sh
RUN sh /tmp/install-scanners.sh && rm /tmp/install-scanners.sh
ENV AzureWebJobsScriptRoot=/home/site/wwwroot \
    AzureFunctionsJobHost__Logging__Console__IsEnabled=true
COPY --from=build /home/site/wwwroot /home/site/wwwroot
