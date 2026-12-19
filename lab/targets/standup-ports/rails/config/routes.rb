Rails.application.routes.draw do
  # Define your application routes per the DSL in https://guides.rubyonrails.org/routing.html

  root "home#index"

  post "/api/register", to: "members#create"
  post "/api/login", to: "sessions#create"
  get "/api/checkins", to: "checkins#index"
  post "/api/checkins", to: "checkins#create"
  get "/api/teams/:team/day/:day", to: "teams#day"
end
