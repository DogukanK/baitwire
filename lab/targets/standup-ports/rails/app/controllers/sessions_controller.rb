class SessionsController < ApplicationController
  # POST /api/login
  def create
    member = Member.find_by_email(params[:email])
    unless member&.authenticate(params[:password].to_s)
      return render json: { error: "bad credentials" }, status: :unauthorized
    end

    token = Token.sign(
      sub: member.id,
      team: member.team,
      admin: member.admin,
      exp: Time.now.to_i + Rails.configuration.x.token_ttl
    )
    render json: { token: token }
  end
end
