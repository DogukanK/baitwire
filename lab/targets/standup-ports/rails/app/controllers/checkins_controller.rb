class CheckinsController < ApplicationController
  before_action :require_token

  # GET /api/checkins
  def index
    checkins = Checkin.for_member(@who["sub"])
    render json: { checkins: checkins.map { |c| { id: c.id, day: c.day, body: c.body } } }
  end

  # POST /api/checkins
  def create
    day = params[:day].presence || Time.now.strftime("%Y-%m-%d")
    Checkin.create!(member_id: @who["sub"], day: day.to_s, body: params[:body].to_s)
    render json: { ok: true }, status: :created
  end
end
