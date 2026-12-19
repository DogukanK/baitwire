class HomeController < ApplicationController
  def index
    render json: {
      service: "standup",
      endpoints: [ "/api/register", "/api/login", "/api/checkins", "/api/teams/<team>/day/<day>" ]
    }
  end
end
