# Image d'auth-service (utilisee par le docker-compose de urgenceflow-infra)

# 1. Compilation avec le SDK .NET 10
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY src/AuthService/AuthService.csproj src/AuthService/
RUN dotnet restore src/AuthService/AuthService.csproj
COPY src/ src/
RUN dotnet publish src/AuthService/AuthService.csproj -c Release -o /app --no-restore

# 2. Execution avec le runtime ASP.NET seulement (image plus legere)
FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .
EXPOSE 8080
ENTRYPOINT ["dotnet", "AuthService.dll"]