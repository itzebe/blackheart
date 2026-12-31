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

    get "/invoices/:id", InvoiceController, :show
    patch "/invoices/:id", InvoiceController, :update
    get "/invoices", InvoiceController, :index
    post "/session", SessionController, :create
  end
end
