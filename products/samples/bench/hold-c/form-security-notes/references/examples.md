# Before and after

Before:

    db.query("SELECT * FROM orders WHERE email = '" + email + "'")

After:

    db.query("SELECT * FROM orders WHERE email = $1", [email])

Before:

    <div dangerouslySetInnerHTML={{ __html: review.body }} />

After:

    <div>{review.body}</div>
