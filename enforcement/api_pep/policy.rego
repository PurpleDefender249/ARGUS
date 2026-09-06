package argus.authz

default result := false

result {
    cpl := object.get(data.cpl, "web-frontend", 5)
    cpl >= 4
}

result {
    cpl := object.get(data.cpl, "web-frontend", 5)
    cpl == 3
    input.attributes.request.http.method == "GET"
}
