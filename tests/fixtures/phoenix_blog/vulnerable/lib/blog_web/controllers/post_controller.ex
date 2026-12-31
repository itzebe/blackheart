defmodule BlogWeb.PostController do
  use BlogWeb, :controller

  def create(conn, params) do
    Blog.Repo.insert(%Blog.Post{})
    json(conn, %{ok: true})
  end

  def delete(conn, params) do
    Blog.Repo.delete(%Blog.Post{})
    json(conn, %{ok: true})
  end
end
