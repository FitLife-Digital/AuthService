# Build the application using the .NET SDK
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Restore NuGet packages
COPY src/AuthService/AuthService.csproj src/AuthService/
RUN dotnet restore src/AuthService/AuthService.csproj

# Copy and publish the application
COPY . .
RUN dotnet publish src/AuthService/AuthService.csproj -c Release -o /app/publish --no-restore

# Use the smaller ASP.NET Core runtime image
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app

# Configure the application port
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080

# Copy the published application
COPY --from=build /app/publish .

# Create a writable directory for NLog files
RUN mkdir -p /app/logs && chown $APP_UID /app/logs

# Run as a non-root user
USER $APP_UID

# Start AuthService
ENTRYPOINT ["dotnet", "AuthService.dll"]