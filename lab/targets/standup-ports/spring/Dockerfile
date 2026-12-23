# Standup (Spring Boot). Build: ./setup.sh   Run: ./run.sh
FROM maven:3.9.16-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS build
WORKDIR /src
COPY pom.xml .
COPY src src
RUN mvn -B -ntp package && chmod a+r target/standup.jar

FROM eclipse-temurin:21.0.13.1_2-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
RUN useradd --system --no-create-home standup
WORKDIR /app
COPY --from=build /src/target/standup.jar .
USER standup
ENV PORT=3110
EXPOSE 3110
ENTRYPOINT ["java", "-jar", "standup.jar"]
