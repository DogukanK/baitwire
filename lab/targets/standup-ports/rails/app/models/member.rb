# A team member. Standup keeps its data in memory in this app (no database):
# the records live in the server process and are seeded from db/seeds.rb at boot.
class Member
  class EmailTaken < StandardError; end

  attr_reader :id, :email, :pw_hash, :team, :admin

  @all = []
  @lock = Mutex.new

  class << self
    def create!(email:, password:, team:, admin: false)
      @lock.synchronize do
        raise EmailTaken if @all.any? { |m| m.email == email }

        member = new(id: @all.size + 1, email: email, pw_hash: pw_hash(password), team: team, admin: admin)
        @all << member
        member
      end
    end

    def find(id)
      @lock.synchronize { @all.find { |m| m.id == id } }
    end

    def find_by_email(email)
      @lock.synchronize { @all.find { |m| m.email == email } }
    end

    def pw_hash(password)
      Digest::SHA256.hexdigest(password)
    end
  end

  def initialize(id:, email:, pw_hash:, team:, admin:)
    @id, @email, @pw_hash, @team, @admin = id, email, pw_hash, team, admin
  end

  def authenticate(password)
    pw_hash == self.class.pw_hash(password)
  end
end
