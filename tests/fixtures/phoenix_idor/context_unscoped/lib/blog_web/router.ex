defmodule BlogWeb.Router do
  use BlogWeb, :router

  pipeline :authenticated do
    plug BlogWeb.RequireUser
  end

  scope "/", BlogWeb do
    pipe_through [:authenticated]

    get "/invoices/:id", InvoiceController, :show
    post "/session", SessionController, :create
  end
end
