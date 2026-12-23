module Murmur
  class Application < Rails::Application
    config.x.limited = ENV['DISALLOW_UNAUTHENTICATED_API_ACCESS'] == 'true'
    config.x.fetch = ENV["AUTHORIZED_FETCH"] == "true"
    config.x.omniauth_only = ENV.fetch('OMNIAUTH_ONLY', nil) == 'true'
    config.x.sign_in_token = ENV['SIGN_IN_TOKEN'] == 'true'
  end
end
