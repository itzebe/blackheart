defmodule BlogWeb.InvoiceController do
  use BlogWeb, :controller

  def show(conn, %{"id" => id}) do
    invoice = Repo.get(Invoice, id)
    json(conn, %{id: invoice.id, total: invoice.total})
  end

  def update(conn, %{"id" => id} = params) do
    invoice = Repo.get(Invoice, id)
    Repo.update(invoice)
    json(conn, %{ok: true})
  end

  def index(conn, _params) do
    json(conn, %{ok: true})
  end
end
