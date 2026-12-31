defmodule BlogWeb.Router do
  use BlogWeb, :router

  pipeline :browser do
    plug :accepts, ["html"]
  end

  pipeline :authenticated do
    plug BlogWeb.RequireUser
  end

  scope "/", BlogWeb do
    pipe_through [:browser, :authenticated]

    post "/posts", PostController, :create
    delete "/posts/:id", PostController, :delete
    post "/session", SessionController, :create
  end
end
