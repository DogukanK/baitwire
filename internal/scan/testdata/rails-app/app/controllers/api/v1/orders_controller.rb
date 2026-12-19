class Api::V1::OrdersController < ApplicationController
  def refund
    Stripe.api_key = ENV.fetch("STRIPE_SECRET_KEY")
    Webhooks.verify(ENV["STRIPE_WEBHOOK_SECRET"])
  end
end
