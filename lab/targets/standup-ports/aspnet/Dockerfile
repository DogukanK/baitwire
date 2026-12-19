# Standup (ASP.NET Core). Build: ./setup.sh   Run: ./run.sh
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Standup.csproj .
RUN dotnet restore
COPY . .
# appsettings.json goes out with the mode it has in the checkout: under a
# umask of 077 only root could read it, and the app does not run as root.
RUN dotnet publish -c Release -o /app --no-restore && chmod -R a+rX /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .
# The app binds $PORT itself (Program.cs), so clear the base image's default port.
ENV ASPNETCORE_ENVIRONMENT=Production \
    ASPNETCORE_HTTP_PORTS= \
    PORT=3107
EXPOSE 3107
USER $APP_UID
ENTRYPOINT ["dotnet", "Standup.dll"]
