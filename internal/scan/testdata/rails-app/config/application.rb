require_relative "boot"
require "rails/all"

module ShopFront
  class Application < Rails::Application
    config.load_defaults 8.0
  end
end
