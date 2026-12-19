# One member's update for one day. In memory, like Member.
class Checkin
  attr_reader :id, :member_id, :day, :body

  @all = []
  @lock = Mutex.new

  class << self
    def create!(member_id:, day:, body:)
      @lock.synchronize do
        checkin = new(id: @all.size + 1, member_id: member_id, day: day, body: body)
        @all << checkin
        checkin
      end
    end

    # A member's own check-ins, newest day first.
    def for_member(member_id)
      @lock.synchronize { @all.select { |c| c.member_id == member_id } }
        .sort { |a, b| [ b.day, a.id ] <=> [ a.day, b.id ] }
    end

    # Every check-in the members of a team made on a day.
    def for_team_day(team, day)
      @lock.synchronize { @all.select { |c| c.day == day } }
        .select { |c| c.member&.team == team }
    end
  end

  def initialize(id:, member_id:, day:, body:)
    @id, @member_id, @day, @body = id, member_id, day, body
  end

  def member
    Member.find(member_id)
  end
end
