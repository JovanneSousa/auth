FROM mcr.microsoft.com/dotnet/sdk:10.0 AS blazor-build
WORKDIR /src

COPY Identix.sln ./
COPY Src/ ./Src/

RUN dotnet restore Src/Identix.Client/Identix.Client.csproj && \
    dotnet publish Src/Identix.Client/Identix.Client.csproj -c Release -o /blazor/publish

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS api-build
WORKDIR /src

COPY Identix.sln ./
COPY Src/ ./Src/

RUN dotnet restore Src/Identix.API/Identix.API.csproj
RUN dotnet publish Src/Identix.API/Identix.API.csproj -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app

COPY --from=api-build /app/publish .
COPY --from=blazor-build /blazor/publish/wwwroot ./wwwroot

ENV ASPNETCORE_ENVIRONMENT=Production
ENV ASPNETCORE_URLS=http://+:8080

EXPOSE 8080

# Executa como usuário não-root nativo das imagens oficiais .NET
USER $APP_UID

ENTRYPOINT ["dotnet", "Identix.API.dll"]