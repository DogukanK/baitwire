class ApplicationController < ActionController::API
  private
    # The payload of the caller's bearer token, or nil when there is no valid one.
    def current
      auth = request.headers["Authorization"].to_s
      Token.verify(auth.delete_prefix("Bearer ")) if auth.start_with?("Bearer ")
    end

    def require_token
      @who = current
      render json: { error: "unauthorized" }, status: :unauthorized unless @who
    end
end
