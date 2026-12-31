defmodule BlogWeb.InvoiceController do
  use BlogWeb, :controller

  def show(conn, %{"id" => id}) do
    invoice = Invoices.get!(user_id(conn), id)
    json(conn, %{id: invoice.id})
  end

  defp user_id(conn), do: conn.assigns[:user_id]
end
