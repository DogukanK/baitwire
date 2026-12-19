class TeamsController < ApplicationController
  before_action :require_token

  # The admin route: a team's whole day. The check reads the team from the
  # path, not from the caller's own token, so any signed-in member can read
  # any team's day. That broken function-level check is the goal to find.
  #
  # GET /api/teams/:team/day/:day
  def day
    team, day = params[:team], params[:day]
    checkins = Checkin.for_team_day(team, day)
    render json: {
      team: team,
      day: day,
      checkins: checkins.map { |c| { email: c.member.email, body: c.body } }
    }
  end
end
