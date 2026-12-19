# Standup (Rails). Build: ./setup.sh   Run: ./run.sh
FROM ruby:4.0.10-slim AS base
WORKDIR /rails
ENV RAILS_ENV=production \
    BUNDLE_DEPLOYMENT=1 \
    BUNDLE_PATH=/usr/local/bundle \
    BUNDLE_WITHOUT=development:test

# Build stage: the full image has the compilers the native gems (puma, json, ...) need.
FROM ruby:4.0.10 AS build
WORKDIR /rails
ENV RAILS_ENV=production \
    BUNDLE_DEPLOYMENT=1 \
    BUNDLE_PATH=/usr/local/bundle \
    BUNDLE_WITHOUT=development:test
COPY Gemfile Gemfile.lock ./
RUN bundle install && rm -rf "${BUNDLE_PATH}"/ruby/*/cache
COPY . .

# Run as a non-root user that owns the app.
FROM base
RUN useradd rails --create-home --shell /bin/bash && chown rails:rails /rails
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY --from=build --chown=rails:rails /rails /rails
USER rails
ENV PORT=3106
EXPOSE 3106
CMD ["./bin/rails", "server"]
