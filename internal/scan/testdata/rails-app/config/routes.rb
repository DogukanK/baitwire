Rails.application.routes.draw do
  # Reveal health status on /up
  get "up" => "rails/health#show", as: :rails_health_check
  root "storefront#index"

  devise_for :users
  resource :account, only: [:show, :update]

  namespace :api do
    namespace :v1 do
      resources :orders, only: [:index, :show] do
        member do
          post :refund
        end
        collection do
          get :search
        end
        resources :items
      end
      get "reports/:year", to: "reports#show"
    end
  end

  scope "/admin" do
    mount Sidekiq::Web => "/sidekiq"
  end
end
