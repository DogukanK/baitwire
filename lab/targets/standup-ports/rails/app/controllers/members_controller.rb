class MembersController < ApplicationController
  # POST /api/register
  def create
    email, password, team = params.values_at(:email, :password, :team)
    if email.blank? || password.blank? || team.blank?
      return render json: { error: "email, password and team are required" }, status: :bad_request
    end

    Member.create!(email: email.to_s, password: password.to_s, team: team.to_s)
    render json: { ok: true }, status: :created
  rescue Member::EmailTaken
    render json: { error: "that email is taken" }, status: :conflict
  end
end
